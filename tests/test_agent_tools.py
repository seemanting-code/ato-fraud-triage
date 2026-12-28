import pathlib
import unittest

import agent_triage
import tools


class TestTools(unittest.TestCase):
    def test_no_answer_key_access(self):
        for module in (tools, agent_triage):
            source = pathlib.Path(module.__file__).read_text(encoding="utf-8")
            self.assertNotIn("answer_key/", source)
            self.assertNotIn("EXPECTED_ACTIONS", source)

    def test_ring_members_rejects_bad_entity_type(self):
        self.assertIn("error", tools.ring_members("account", "U1"))

    def test_tool_schemas_match_functions(self):
        names = {s["function"]["name"] for s in tools.TOOL_SCHEMAS}
        self.assertEqual(names, set(tools.TOOLS))

    def test_mock_run_produces_valid_note_and_trajectory(self):
        note, trajectory, _ = agent_triage.run_case(
            "shared_ip_1", "Alert: IP 153.133.107.157 is shared.",
            agent_triage.mock_chat_factory())
        self.assertIn("recommended_action", note)
        self.assertEqual(len(trajectory), 1)
        self.assertEqual(trajectory[0]["tool"], "ip_prevalence")



class TestHardening(unittest.TestCase):
    def test_code_fence_stripped(self):
        import json as _json
        note = {"summary": "s", "key_signals": [], "likely_pattern": "p",
                "confidence": "low", "recommended_action": "ignore",
                "missing_evidence": []}
        parsed = agent_triage.validate_note(
            "```json\n" + _json.dumps(note) + "\n```")
        self.assertEqual(parsed["recommended_action"], "ignore")

    def test_validate_rejects_wrong_types(self):
        import json as _json
        note = {"summary": 1, "key_signals": "x", "likely_pattern": "p",
                "confidence": "low", "recommended_action": "ignore",
                "missing_evidence": []}
        with self.assertRaises(ValueError):
            agent_triage.validate_note(_json.dumps(note))

    def test_flagged_entities_has_no_label_columns(self):
        result = tools.flagged_entities()
        for entity in result["entities"]:
            self.assertNotIn("ring_type", entity)
            self.assertIn("fail_rate", entity)


if __name__ == "__main__":
    unittest.main()
