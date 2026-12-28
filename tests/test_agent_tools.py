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


if __name__ == "__main__":
    unittest.main()
