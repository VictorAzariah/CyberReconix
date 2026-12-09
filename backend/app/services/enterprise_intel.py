"""
Enterprise Attack Surface Intelligence & Asset Graph Service.
Implements passive asset discovery, review-queue staging for unverified assets,
and Company -> Domain -> Subdomain -> IP -> Service -> Web App -> Finding graph building.
"""

from __future__ import annotations

import json
import uuid
from typing import Any, Dict, List, Optional

from app.core.database import Database, row_to_dict, rows_to_dicts, utcnow_iso
from app.core.scope_engine import ScopeEngine


class AssetRepository:
    """Manages project-isolated assets, asset edges, and the unverified review queue."""

    def __init__(self, db: Database, scope_engine: ScopeEngine) -> None:
        self.db = db
        self.scope_engine = scope_engine

    def upsert_asset(
        self,
        *,
        project_id: str,
        asset_type: str,
        value: str,
        ip_address: str = "",
        domain: str = "",
        port: Optional[int] = None,
        protocol: str = "",
        service_name: str = "",
        service_version: str = "",
        url: str = "",
        verification_status: str = "verified",
        discovery_source: str = "",
        metadata: Optional[Dict[str, Any]] = None,
    ) -> str:
        norm_val = value.strip().lower()
        now = utcnow_iso()
        with self.db.connection() as conn:
            existing = row_to_dict(
                conn.execute(
                    "SELECT id, verification_status, metadata_json FROM assets WHERE project_id = ? AND asset_type = ? AND normalized_value = ?",
                    (project_id, asset_type, norm_val),
                ).fetchone()
            )
            if existing:
                old_meta = json.loads(existing.get("metadata_json") or "{}")
                if metadata:
                    old_meta.update(metadata)
                # Preserve verified status once approved; only upgrade unverified -> verified when requested
                final_ver = existing["verification_status"]
                if final_ver == "unverified" and verification_status == "verified":
                    final_ver = "verified"
                conn.execute(
                    """
                    UPDATE assets
                    SET ip_address = COALESCE(NULLIF(?, ''), ip_address),
                        domain = COALESCE(NULLIF(?, ''), domain),
                        port = COALESCE(?, port),
                        protocol = COALESCE(NULLIF(?, ''), protocol),
                        service_name = COALESCE(NULLIF(?, ''), service_name),
                        service_version = COALESCE(NULLIF(?, ''), service_version),
                        url = COALESCE(NULLIF(?, ''), url),
                        verification_status = ?,
                        metadata_json = ?,
                        updated_at = ?
                    WHERE id = ?
                    """,
                    (
                        ip_address,
                        domain,
                        port,
                        protocol,
                        service_name,
                        service_version,
                        url,
                        final_ver,
                        json.dumps(old_meta),
                        now,
                        existing["id"],
                    ),
                )
                return existing["id"]

            asset_id = f"ast-{uuid.uuid4().hex[:12]}"
            conn.execute(
                """
                INSERT INTO assets (
                    id, project_id, asset_type, value, normalized_value, ip_address, domain,
                    port, protocol, service_name, service_version, url, verification_status,
                    discovery_source, metadata_json, created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    asset_id,
                    project_id,
                    asset_type,
                    value.strip(),
                    norm_val,
                    ip_address,
                    domain,
                    port,
                    protocol,
                    service_name,
                    service_version,
                    url,
                    verification_status,
                    discovery_source,
                    json.dumps(metadata or {}),
                    now,
                    now,
                ),
            )
            return asset_id

    def add_edge(self, project_id: str, source_asset_id: str, target_asset_id: str, relation: str) -> None:
        if not source_asset_id or not target_asset_id or source_asset_id == target_asset_id:
            return
        with self.db.connection() as conn:
            conn.execute(
                """
                INSERT OR IGNORE INTO asset_edges (id, project_id, source_asset_id, target_asset_id, relation, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (f"edg-{uuid.uuid4().hex[:12]}", project_id, source_asset_id, target_asset_id, relation, utcnow_iso()),
            )

    def list_assets(
        self,
        project_id: Optional[str] = None,
        asset_type: Optional[str] = None,
        verification_status: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        clauses = ["1=1"]
        params: List[Any] = []
        if project_id:
            clauses.append("project_id = ?")
            params.append(project_id)
        if asset_type:
            clauses.append("asset_type = ?")
            params.append(asset_type)
        if verification_status:
            clauses.append("verification_status = ?")
            params.append(verification_status)
        sql = f"SELECT * FROM assets WHERE {' AND '.join(clauses)} ORDER BY created_at DESC"
        with self.db.connection() as conn:
            rows = rows_to_dicts(conn.execute(sql, params).fetchall())
        for r in rows:
            r["metadata"] = json.loads(r.pop("metadata_json", "{}"))
        return rows

    def review_assets(self, project_id: str, asset_ids: List[str], action: str, add_to_scope: bool = True) -> int:
        new_status = "verified" if action == "approve" else "excluded"
        reviewed_items: List[tuple[str, str]] = []
        with self.db.connection() as conn:
            for aid in asset_ids:
                row = row_to_dict(
                    conn.execute("SELECT * FROM assets WHERE id = ? AND project_id = ?", (aid, project_id)).fetchone()
                )
                if not row:
                    continue
                conn.execute(
                    "UPDATE assets SET verification_status = ?, updated_at = ? WHERE id = ?",
                    (new_status, utcnow_iso(), aid),
                )
                reviewed_items.append((row["value"], row["asset_type"]))

        for val, atype in reviewed_items:
            if action == "approve" and add_to_scope:
                self.scope_engine.add_verified_target_to_scope(project_id, val, atype)
            elif action == "exclude":
                policy = self.scope_engine.get_scope(project_id)
                if atype == "ip" and val not in policy.excluded_ips:
                    policy.excluded_ips.append(val)
                    self.scope_engine.update_scope(project_id, policy)
                elif atype in ("domain", "subdomain") and val not in policy.excluded_domains:
                    policy.excluded_domains.append(val)
                    self.scope_engine.update_scope(project_id, policy)

        self.db.log_activity("asset_review", f"{action} applied to {len(reviewed_items)} asset(s)", project_id=project_id)
        return len(reviewed_items)

    def get_asset_graph(self, project_id: str) -> Dict[str, Any]:
        """
        Return nodes and edges representing:
        Company -> Domain -> Subdomain -> IP -> Service -> Web App -> Finding.
        """
        assets = self.list_assets(project_id=project_id)
        with self.db.connection() as conn:
            edges = rows_to_dicts(
                conn.execute("SELECT * FROM asset_edges WHERE project_id = ?", (project_id,)).fetchall()
            )
            findings = rows_to_dicts(
                conn.execute("SELECT id, asset, title, severity FROM findings WHERE project_id = ?", (project_id,)).fetchall()
            )

        nodes = [
            {
                "id": a["id"],
                "label": a["value"],
                "type": a["asset_type"],
                "verification_status": a["verification_status"],
                "metadata": a["metadata"],
            }
            for a in assets
        ]
        graph_edges = [
            {"id": e["id"], "source": e["source_asset_id"], "target": e["target_asset_id"], "relation": e["relation"]}
            for e in edges
        ]

        # Link findings to matching asset nodes
        asset_by_val = {a["value"].lower(): a["id"] for a in assets}
        for fnd in findings:
            fnode_id = fnd["id"]
            nodes.append({
                "id": fnode_id,
                "label": fnd["title"],
                "type": "finding",
                "severity": fnd["severity"],
                "verification_status": "verified",
            })
            match_id = asset_by_val.get((fnd["asset"] or "").lower())
            if match_id:
                graph_edges.append({
                    "id": f"fedge-{fnode_id}",
                    "source": match_id,
                    "target": fnode_id,
                    "relation": "has_finding",
                })

        return {"project_id": project_id, "nodes": nodes, "edges": graph_edges}
