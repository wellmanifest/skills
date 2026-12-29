# SPDX-License-Identifier: Apache-2.0
"""Conformance and live read-only invocation tests for standard/dockuri.json."""

from __future__ import annotations

import importlib
import inspect
import json
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STD_DIR = ROOT / "standard"
MANIFEST_PATH = STD_DIR / "dockuri.json"
SECRET_PATTERN = re.compile(
    r"(?:"
    + "gh"
    + r"p_|"
    + "github_"
    + r"pat_|"
    + "sk"
    + r"-[A-Za-z0-9_-]{12,}|"
    + "AK"
    + r"IA[0-9A-Z]{16}|"
    + "PRIV"
    + r"ATE KEY|"
    + r"bearer\s+[A-Za-z0-9._-]{16,})",
    re.IGNORECASE,
)


def _load_strict(path: Path) -> dict:
    def unique_object(pairs: list[tuple[str, object]]) -> dict:
        result: dict = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate JSON key: {key}")
            result[key] = value
        return result

    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_object)


class SkillsDockuriManifestTests(unittest.TestCase):
    def _assert_closed_schema(self, schema: object, path: str) -> None:
        self.assertIsInstance(schema, dict, f"{path}: schema must be an object")
        assert isinstance(schema, dict)
        stype = schema.get("type")
        if stype == "object":
            additional = schema.get("additionalProperties")
            self.assertIsNot(additional, True, f"{path}: additionalProperties=true is open")
            props = schema.get("properties")
            if isinstance(props, dict) and props:
                for key, sub in props.items():
                    self._assert_closed_schema(sub, f"{path}.properties.{key}")
            else:
                self.assertTrue(
                    additional is False or (isinstance(additional, dict) and bool(additional)),
                    f"{path}: object schema needs closed properties or typed additionalProperties",
                )
            if isinstance(additional, dict) and "type" in additional:
                self._assert_closed_schema(additional, f"{path}.additionalProperties")
        elif stype == "array":
            items = schema.get("items")
            self.assertIsInstance(items, dict, f"{path}: array schema requires items object")
            self._assert_closed_schema(items, f"{path}.items")
        else:
            self.assertIsNotNone(stype, f"{path}: schema must declare type")

    def test_manifest_is_closed_read_only_and_secret_free(self) -> None:
        raw_text = MANIFEST_PATH.read_text(encoding="utf-8")
        self.assertIsNone(SECRET_PATTERN.search(raw_text))
        self.assertNotIn("/" + "home/", raw_text)

        manifest = _load_strict(MANIFEST_PATH)
        self.assertEqual(manifest["schema"], "wellmanifest.dockuri/manifest/v1")
        self.assertEqual(manifest["app"], "wellmanifest-skills")
        self.assertEqual(manifest["repository"], "https://github.com/wellmanifest/skills")
        self.assertEqual(manifest["authority"], "catalog_only_no_execution_grant")
        self.assertIs(manifest["grants_execution_authority"], False)

        ops = manifest["operations"]
        self.assertEqual(len(ops), 4)
        self.assertEqual(len({op["id"] for op in ops}), 4)
        self.assertEqual(len({op["uri"] for op in ops}), 4)

        for op in ops:
            self.assertTrue(op["uri"].startswith("proc://wellmanifest-skills/"))
            self.assertTrue(op["uri"].endswith("/v1"))
            self.assertTrue(op["effects"])
            self.assertTrue(set(op["effects"]).issubset({"pure", "read"}))
            self.assertEqual(op["inputSchema"]["type"], "object")
            self.assertIs(op["inputSchema"]["additionalProperties"], False)
            self._assert_closed_schema(op["outputSchema"], f"{op['id']}.outputSchema")

    def test_all_four_runtime_refs_resolve_match_signatures_and_invoke(self) -> None:
        original_path = list(sys.path)
        try:
            for entry in (str(ROOT), str(STD_DIR)):
                if entry not in sys.path:
                    sys.path.insert(0, entry)

            manifest = _load_strict(MANIFEST_PATH)
            ops_by_id = {op["id"]: op for op in manifest["operations"]}
            resolved: dict[str, object] = {}
            for op in manifest["operations"]:
                rel_path, symbol = op["runtimeRef"].split(":", 1)
                self.assertTrue(rel_path.startswith("standard/"), rel_path)
                mod_name = rel_path.removeprefix("standard/").removesuffix(".py")
                module = importlib.import_module(mod_name)
                target = getattr(module, symbol, None)
                self.assertTrue(callable(target), f"{op['runtimeRef']} is not callable")
                params = set(inspect.signature(target).parameters)
                self.assertTrue(set(op["inputSchema"]["required"]).issubset(params))
                self.assertTrue(set(op["inputSchema"]["properties"]).issubset(params))
                resolved[op["id"]] = target

            execution_fixtures = importlib.import_module("execution_fixtures")
            skill_io = importlib.import_module("skill_io")

            op_key = next(iter(execution_fixtures.OPERATIONS))
            plan = execution_fixtures.plan_example(op_key)
            validated_plan = resolved["skills_validate_plan"](plan)
            plan_schema = ops_by_id["skills_validate_plan"]["outputSchema"]
            self.assertTrue(set(plan_schema["required"]).issubset(validated_plan))
            self.assertTrue(set(validated_plan).issubset(plan_schema["properties"]))
            self.assertTrue(
                all(isinstance(item, str) for item in validated_plan["requiredGrantBindings"])
            )
            self.assertTrue(validated_plan["operationId"])

            profile = skill_io.load_strict_json(
                STD_DIR / "repository-initial-ref.operation-profile.json"
            )
            self.assertIsNone(resolved["skills_validate_profile"](profile))

            catalog = resolved["skills_load_error_catalog"]()
            cat_schema = ops_by_id["skills_load_error_catalog"]["outputSchema"]
            cat_req = set(cat_schema["additionalProperties"]["required"])
            self.assertGreaterEqual(len(catalog), 14)
            for entry in catalog.values():
                self.assertEqual(set(entry), cat_req)
                self.assertIsInstance(entry["retryable"], bool)

            digest = resolved["skills_canonical_digest"]({"a": 1})
            self.assertIsInstance(digest, str)
            self.assertEqual(len(digest), 64)
        finally:
            sys.path[:] = original_path


if __name__ == "__main__":
    unittest.main()
