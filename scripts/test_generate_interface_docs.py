"""Static checks for standalone route extraction. No server is needed."""

import re
import unittest
from unittest.mock import patch

import generate_interface_docs as docs


class RouteIndexTests(unittest.TestCase):
    def test_dispatch_matches_reference(self):
        page = (docs.ROOT / "docs/interfaces/http-rest-api.md").read_text()
        table = page.split("<!-- routes:start -->")[1].split("<!-- routes:end -->")[0]
        self.assertEqual(table.strip(), docs.routes())
        # The status table lists 501 exactly when a handler answers it: the coordinator's
        # refused routing class and a shard's route fence on a store without one.
        coordinator = (docs.ROOT / "src/cluster/coordinator.rs").read_text()
        refused = coordinator.split("fn refuse_or_forward_to_single_shard(", 1)[1].split("\nfn ", 1)[0]
        fence = (docs.ROOT / "src/server/route_fence.rs").read_text()
        fence_handler = fence.split("pub fn handle_route_fence(", 1)[1].split("\npub fn ", 1)[0]
        answers_501 = any(re.search(r"\(\s*501,", body) for body in (refused, fence_handler))
        self.assertEqual(page.count("| `501` | Not Implemented |"), 1 if answers_501 else 0)

    def test_dynamic_and_literal_routes(self):
        table = docs.routes().splitlines()
        self.assertIn("| `DELETE` | `/api/v1/traces/{id}` | Write |", table)
        self.assertIn("| `GET` | `/api/v1/traces/{id}` | Admin |", table)
        self.assertIn(
            "| `GET` | `/api/v1/internal/shard/export` | "
            "Superuser, or Admin without row-level security policies |",
            table,
        )
        self.assertIn(
            "| `GET` | `/api/v1/internal/shard/export_scores` | "
            "Superuser, or Admin without row-level security policies |",
            table,
        )
        self.assertIn(
            "| `POST` | `/api/v1/internal/shard/import` | "
            "Superuser, or Admin without row-level security policies |",
            table,
        )
        self.assertIn(
            "| `GET` | `/api/v1/internal/shard/rebalance_inventory` | "
            "Superuser, or Admin without row-level security policies |",
            table,
        )
        self.assertIn(
            "| `POST` | `/api/v1/internal/shard/prune_traces` | "
            "Superuser, or Admin without row-level security policies |",
            table,
        )
        self.assertIn(
            "| `GET` | `/api/v1/replication/wal` | "
            "Superuser, or Admin without row-level security policies |",
            table,
        )
        self.assertIn(
            "| `GET` | `/api/v1/stream` | "
            "Superuser, or Admin without row-level security policies |",
            table,
        )
        self.assertIn(
            "| `GET` | `/api/v1/admin/queries` | "
            "Superuser, or Admin without row-level security policies |",
            table,
        )
        self.assertIn(
            "| `GET` | `/api/v1/audit/logs` | "
            "Superuser, or Admin without row-level security policies |",
            table,
        )
        # Answered before dispatch, in the replica-guard handler.
        self.assertIn("| `POST` | `/api/v1/internal/shard/route_fence` | Admin |", table)
        self.assertIn("| `GET` | `/api/v1/system/capabilities` | Admin |", table)
        self.assertIn("| `GET` | `/v1/config` | Read |", table)
        self.assertIn("| `HEAD` | `/v1/namespaces/{namespace}` | Read |", table)
        self.assertIn("| `GET` | `/v1/trajectdb/namespaces` | Read |", table)
        self.assertIn("| `POST` | `/v1/trajectdb/namespaces` | Write |", table)
        self.assertIn(
            "| `HEAD` | `/v1/trajectdb/namespaces/{namespace}/tables/{table}` | Read |",
            table,
        )


if __name__ == "__main__":
    unittest.main()
